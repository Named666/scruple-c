/* Positive interoperability smoke only. This is not a node/session daemon. */
#define _POSIX_C_SOURCE 200809L
#include "p2p_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

static int unhex(const char *text, uint8_t *bytes, size_t count)
{
    if (strlen(text) != count * 2) return 0;
    for (size_t i = 0; i < count; ++i) {
        int hi = nibble(text[i * 2]), lo = nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        bytes[i] = (uint8_t)(hi * 16 + lo);
    }
    return 1;
}

static int read_all(int fd, uint8_t *data, size_t len)
{
    while (len != 0) {
        ssize_t n = recv(fd, data, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        data += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

static int receive_frame(int fd, XslP2pFrameHeader *header, uint8_t *payload, size_t cap)
{
    uint8_t wire[XSL_P2P_FRAME_HEADER_SIZE];
    return read_all(fd, wire, sizeof wire) &&
           xsl_p2p_frame_header_decode(XSL_DEVNET, wire, sizeof wire, header) == XSL_P2P_OK &&
           header->payload_len <= cap && read_all(fd, payload, header->payload_len);
}

static int send_frame(int fd, uint8_t kind, const uint8_t *payload, size_t len)
{
    uint8_t wire[256];
    size_t count;
    if (xsl_p2p_frame_encode(XSL_DEVNET, kind, payload, len, wire, sizeof wire, &count)
        != XSL_P2P_OK) return 0;
    size_t sent = 0;
    while (sent < count) {
        ssize_t n = send(fd, wire + sent, count - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return 1;
}

static int check_exchange(int fd, const XslHash genesis, const XslHash tip,
                          const uint8_t expected[XSL_HEADER_SIZE])
{
    uint8_t payload[XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR];
    XslP2pFrameHeader hdr;
    XslP2pHello peer, local = {0};
    if (!receive_frame(fd, &hdr, payload, sizeof payload) || hdr.kind != XSL_P2P_MSG_HELLO ||
        xsl_p2p_hello_decode(payload, hdr.payload_len, &peer) != XSL_P2P_OK ||
        peer.height != 1 || memcmp(peer.tip, tip, sizeof peer.tip)) {
        fputs("The expected Rust devnet HELLO was not received\n", stderr);
        return 0;
    }

    memcpy(local.tip, genesis, sizeof local.tip);
    size_t len;
    if (xsl_p2p_hello_encode(&local, payload, sizeof payload, &len) != XSL_P2P_OK ||
        !send_frame(fd, XSL_P2P_MSG_HELLO, payload, len)) return 0;

    /* GET_HEADERS payload: u16 LE locator count followed by 32-byte IDs. */
    payload[0] = 1;
    payload[1] = 0;
    memcpy(payload + 2, genesis, XSL_HASH_SIZE);
    if (!send_frame(fd, XSL_P2P_MSG_GET_HEADERS, payload, 2 + XSL_HASH_SIZE)) return 0;
    for (size_t i = 0; i < 4; ++i) {
        if (!receive_frame(fd, &hdr, payload, sizeof payload)) return 0;
        if (hdr.kind == XSL_P2P_MSG_HEADERS) {
            /* HEADERS payload: exactly one 85-byte canonical block header. */
            return hdr.payload_len == 2 + XSL_HEADER_SIZE && payload[0] == 1 &&
                   payload[1] == 0 && !memcmp(payload + 2, expected, XSL_HEADER_SIZE);
        }
        if (hdr.kind == XSL_P2P_MSG_PING && hdr.payload_len == 8) {
            if (!send_frame(fd, XSL_P2P_MSG_PONG, payload, hdr.payload_len)) return 0;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fputs("Usage: loopback_probe PORT GENESIS_HASH TIP_HASH EXPECTED_HEADER_HEX\n", stderr);
        return 2;
    }
    char *end;
    errno = 0;
    unsigned long port = strtoul(argv[1], &end, 10);
    XslHash genesis, tip;
    uint8_t expected[XSL_HEADER_SIZE];
    if (errno || !*argv[1] || *end || port == 0 || port > 65535 ||
        !unhex(argv[2], genesis, sizeof genesis) || !unhex(argv[3], tip, sizeof tip) ||
        !unhex(argv[4], expected, sizeof expected)) return 2;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    const struct timeval timeout = { .tv_sec = 3, .tv_usec = 0 };
    (void)signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    int ok = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0 &&
             setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) == 0 &&
             connect(fd, (const struct sockaddr *)&addr, sizeof addr) == 0 &&
             check_exchange(fd, genesis, tip, expected);
    if (close(fd) < 0) ok = 0;
    if (!ok) {
        fputs("Devnet loopback handshake/header comparison failed\n", stderr);
        return 1;
    }
    puts("C P2P codec: Rust devnet HELLO and exact block 1 HEADERS over loopback TCP passed");
    return 0;
}
