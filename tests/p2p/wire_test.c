#include "p2p_wire.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)data[i]);
    putchar('\n');
}

/* Normal protocol fixtures emitted by the pinned Rust oracle as well. */
static void vectors(void)
{
    uint8_t data[256], frame[256 + XSL_P2P_FRAME_HEADER_SIZE];
    for (size_t i = 0; i < sizeof data; ++i) data[i] = (uint8_t)i;
    const XslNetwork networks[] = { XSL_MAINNET, XSL_TESTNET, XSL_DEVNET };
    for (size_t i = 0; i < sizeof networks / sizeof *networks; ++i) {
        size_t written;
        assert(xsl_p2p_frame_encode(networks[i], XSL_P2P_MSG_GET_PEERS, NULL, 0,
                                    frame, sizeof frame, &written) == XSL_P2P_OK);
        hex(frame, written);
        assert(xsl_p2p_frame_encode(networks[i], XSL_P2P_MSG_PING, data, 8,
                                    frame, sizeof frame, &written) == XSL_P2P_OK);
        hex(frame, written);
        assert(xsl_p2p_frame_encode(networks[i], XSL_P2P_MSG_BLOCK, data, sizeof data,
                                    frame, sizeof frame, &written) == XSL_P2P_OK);
        hex(frame, written);
        /* Unknown type values remain representable for dispatch policy. */
        assert(xsl_p2p_frame_encode(networks[i], 255, NULL, 0,
                                    frame, sizeof frame, &written) == XSL_P2P_OK);
        hex(frame, written);
    }

    const uint8_t addresses[][128] = { "", "127.0.0.1:18333", "[::1]:18333", "n\xc3\xb8" "de" };
    uint8_t payload[XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR];
    XslP2pHello greeting = { .height = UINT64_C(0x0102030405060708) };
    memcpy(greeting.tip, data, sizeof greeting.tip);
    for (size_t i = 0; i < sizeof addresses / sizeof *addresses; ++i) {
        greeting.address = addresses[i];
        greeting.address_len = strlen((const char *)addresses[i]);
        size_t written;
        assert(xsl_p2p_hello_encode(&greeting, payload, sizeof payload, &written) == XSL_P2P_OK);
        hex(payload, written);
    }
    greeting.address = data;
    memset(data, 'a', XSL_P2P_MAX_ADVERTISED_ADDR);
    greeting.address_len = XSL_P2P_MAX_ADVERTISED_ADDR;
    size_t written;
    assert(xsl_p2p_hello_encode(&greeting, payload, sizeof payload, &written) == XSL_P2P_OK);
    hex(payload, written);
}

static void frames(void)
{
    uint8_t bytes[36] = {0};
    uint8_t msg[] = { 1, 2, 0, 4, 5, 6, 7, 8 };
    XslP2pFrame view = { .header.kind = 100 };
    XslP2pFrameHeader header = {0};
    size_t count = 200, first, second;
    assert(xsl_p2p_frame_header_decode(XSL_MAINNET, NULL, 0, &header) == XSL_P2P_NEED_MORE);
    assert(xsl_p2p_frame_encode(XSL_DEVNET, XSL_P2P_MSG_PING, msg, sizeof msg, bytes,
                                2, &count) == XSL_P2P_NO_SPACE);
    assert(count == 200 && bytes[0] == 0);
    assert(xsl_p2p_frame_encode(XSL_DEVNET, XSL_P2P_MSG_PING, msg, sizeof msg, bytes,
                                sizeof bytes, &first) == XSL_P2P_OK);
    assert(xsl_p2p_frame_encode(XSL_DEVNET, XSL_P2P_MSG_GET_PEERS, NULL, 0, bytes + first,
                                sizeof(bytes) - first, &second) == XSL_P2P_OK);
    assert(xsl_p2p_frame_header_decode(XSL_DEVNET, bytes, 9, &header) == XSL_P2P_OK);
    assert(header.kind == XSL_P2P_MSG_PING && header.payload_len == sizeof msg);
    for (size_t split = 0; split < first; ++split) {
        assert(xsl_p2p_frame_prefix(XSL_DEVNET, bytes, split, &view, &count) == XSL_P2P_NEED_MORE);
        assert(view.header.kind == 100 && count == 200);
    }
    assert(xsl_p2p_frame_decode(XSL_TESTNET, bytes, first, &view) == XSL_P2P_BAD_MAGIC);
    assert(xsl_p2p_frame_decode((XslNetwork)9, bytes, first, &view) == XSL_P2P_BAD_NETWORK);
    assert(xsl_p2p_frame_decode(XSL_DEVNET, bytes, first + second, &view) == XSL_P2P_TRAILING);
    assert(view.header.kind == 100);
    assert(xsl_p2p_frame_prefix(XSL_DEVNET, bytes, first + second, &view, &count) == XSL_P2P_OK);
    assert(count == first && view.header.kind == XSL_P2P_MSG_PING);
    assert(view.header.payload_len == sizeof msg && !memcmp(view.payload, msg, sizeof msg));
    assert(xsl_p2p_frame_decode(XSL_DEVNET, bytes + count, second, &view) == XSL_P2P_OK);
    assert(view.header.kind == XSL_P2P_MSG_GET_PEERS && view.header.payload_len == 0);
    assert(view.payload == NULL);

    size_t max = XSL_P2P_MAX_FRAME_PAYLOAD;
    size_t capacity = XSL_P2P_FRAME_HEADER_SIZE + max;
    uint8_t *large = calloc(capacity, 1);
    assert(large);
    assert(xsl_p2p_frame_encode(XSL_MAINNET, XSL_P2P_MSG_BLOCK, large + 9, max, large,
                                capacity, &count) == XSL_P2P_OK);
    assert(count == capacity);
    assert(xsl_p2p_frame_decode(XSL_MAINNET, large, capacity, &view) == XSL_P2P_OK);
    assert(view.header.payload_len == max && view.payload == large + XSL_P2P_FRAME_HEADER_SIZE);
    assert(xsl_p2p_frame_header_encode(XSL_MAINNET, XSL_P2P_MSG_BLOCK, max + 1, large,
                                       capacity) == XSL_P2P_OVERSIZED);
    assert(xsl_p2p_frame_header_decode(XSL_MAINNET, large, 9, &header) == XSL_P2P_OK);
    assert(header.payload_len == max);
    assert(large[5] == 0xc0 && large[6] == 0x42 && large[7] == 0x0f && large[8] == 0);
    ++large[5]; /* The next payload size is outside the codec's contract. */
    assert(xsl_p2p_frame_header_decode(XSL_MAINNET, large, 9, &header) == XSL_P2P_OVERSIZED);
    assert(header.payload_len == max);
    free(large);
}

static void greetings(void)
{
    uint8_t data[XSL_P2P_HELLO_FIXED_SIZE + XSL_P2P_MAX_ADVERTISED_ADDR] = {0};
    const uint8_t unicode[] = { 'n', 0xc3, 0xb8, 'd', 'e', 0xf0, 0x9f, 0x8c, 0x90 };
    XslP2pHello original = { .height = UINT64_MAX, .address = unicode, .address_len = sizeof unicode };
    for (size_t i = 0; i < sizeof original.tip; ++i) original.tip[i] = (uint8_t)(31u - i);
    XslP2pHello view = {0};
    size_t size = 900;
    assert(xsl_p2p_hello_encode(&original, data, 41, &size) == XSL_P2P_NO_SPACE);
    assert(size == 900 && data[0] == 0);
    assert(xsl_p2p_hello_encode(&original, data, sizeof data, &size) == XSL_P2P_OK);
    for (size_t i = 0; i < size; ++i)
        assert(xsl_p2p_hello_decode(data, i, &view) == XSL_P2P_BAD_HELLO);
    assert(view.height == 0);
    assert(xsl_p2p_hello_decode(data, size, &view) == XSL_P2P_OK);
    assert(view.height == original.height && view.address_len == sizeof unicode);
    assert(!memcmp(view.tip, original.tip, sizeof view.tip));
    assert(!memcmp(view.address, unicode, sizeof unicode));
    assert(xsl_p2p_hello_decode(data, size + 1, &view) == XSL_P2P_BAD_HELLO);
    original.address_len = XSL_P2P_MAX_ADVERTISED_ADDR + 1;
    original.address = data;
    assert(xsl_p2p_hello_encode(&original, data, sizeof data, &size) == XSL_P2P_BAD_HELLO);

    original.address = NULL;
    original.address_len = 0;
    assert(xsl_p2p_hello_encode(&original, data, sizeof data, &size) == XSL_P2P_OK);
    assert(size == XSL_P2P_HELLO_FIXED_SIZE);
    assert(xsl_p2p_hello_decode(data, size, &view) == XSL_P2P_OK);
    assert(view.address == NULL && view.address_len == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--vectors")) {
        vectors();
        return 0;
    }
    assert(argc == 1);
    frames();
    greetings();
    puts("p2p wire: frames, prefix splits, exact bounds, and HELLO passed");
    return 0;
}
