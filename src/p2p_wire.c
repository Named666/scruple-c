#include "p2p_wire.h"

#include <string.h>

static const uint8_t *magic_for(XslNetwork network)
{
    static const uint8_t mainnet[4] = { 'X', 'S', 'L', '1' };
    static const uint8_t testnet[4] = { 'X', 'S', 'L', 'T' };
    static const uint8_t devnet[4] = { 'X', 'S', 'L', 'D' };
    switch (network) {
        case XSL_MAINNET: return mainnet;
        case XSL_TESTNET: return testnet;
        case XSL_DEVNET:  return devnet;
        default:          return NULL;
    }
}

static uint64_t read_le(const uint8_t *bytes, size_t len)
{
    uint64_t value = 0;
    for (size_t i = 0; i < len; ++i) value |= (uint64_t)bytes[i] << (8u * i);
    return value;
}

static void write_le(uint8_t *bytes, size_t len, uint64_t value)
{
    for (size_t i = 0; i < len; ++i) {
        bytes[i] = (uint8_t)(value & UINT64_C(255));
        value >>= 8;
    }
}

XslP2pStatus xsl_p2p_frame_header_encode(XslNetwork network, uint8_t kind,
                                       size_t payload_len, uint8_t *out,
                                       size_t out_cap)
{
    const uint8_t *magic = magic_for(network);
    if (!magic) return XSL_P2P_BAD_NETWORK;
    if (payload_len > XSL_P2P_MAX_FRAME_PAYLOAD) return XSL_P2P_OVERSIZED;
    if (out_cap < XSL_P2P_FRAME_HEADER_SIZE) return XSL_P2P_NO_SPACE;
    if (!out) return XSL_P2P_BAD_ARGUMENT;
    memcpy(out, magic, 4);
    out[4] = kind;
    write_le(out + 5, 4, payload_len);
    return XSL_P2P_OK;
}

XslP2pStatus xsl_p2p_frame_header_decode(XslNetwork network, const uint8_t *data,
                                       size_t len, XslP2pFrameHeader *out)
{
    const uint8_t *magic = magic_for(network);
    if (!magic) return XSL_P2P_BAD_NETWORK;
    if (!out || (!data && len)) return XSL_P2P_BAD_ARGUMENT;
    if (len < XSL_P2P_FRAME_HEADER_SIZE) return XSL_P2P_NEED_MORE;
    if (memcmp(data, magic, 4)) return XSL_P2P_BAD_MAGIC;
    const uint64_t payload_len = read_le(data + 5, 4);
    if (payload_len > XSL_P2P_MAX_FRAME_PAYLOAD) return XSL_P2P_OVERSIZED;
    XslP2pFrameHeader header = { data[4], (size_t)payload_len };
    *out = header;
    return XSL_P2P_OK;
}

XslP2pStatus xsl_p2p_frame_encode(XslNetwork network, uint8_t kind,
                                const uint8_t *payload, size_t payload_len,
                                uint8_t *out, size_t out_cap, size_t *written)
{
    uint8_t header[XSL_P2P_FRAME_HEADER_SIZE];
    const XslP2pStatus status =
        xsl_p2p_frame_header_encode(network, kind, payload_len, header, sizeof header);
    if (status != XSL_P2P_OK) return status;
    if (out_cap < sizeof header || payload_len > out_cap - sizeof header)
        return XSL_P2P_NO_SPACE;
    if (!out || !written || (!payload && payload_len)) return XSL_P2P_BAD_ARGUMENT;
    if (payload_len) memmove(out + sizeof header, payload, payload_len);
    memcpy(out, header, sizeof header);
    *written = sizeof header + payload_len;
    return XSL_P2P_OK;
}

XslP2pStatus xsl_p2p_frame_prefix(XslNetwork network, const uint8_t *data, size_t len,
                                XslP2pFrame *out, size_t *consumed)
{
    if (!out || !consumed) return XSL_P2P_BAD_ARGUMENT;
    XslP2pFrameHeader header;
    const XslP2pStatus status = xsl_p2p_frame_header_decode(network, data, len, &header);
    if (status != XSL_P2P_OK) return status;
    if (header.payload_len > len - XSL_P2P_FRAME_HEADER_SIZE) return XSL_P2P_NEED_MORE;
    XslP2pFrame view = { header, header.payload_len ? data + XSL_P2P_FRAME_HEADER_SIZE : NULL };
    *consumed = XSL_P2P_FRAME_HEADER_SIZE + header.payload_len;
    *out = view;
    return XSL_P2P_OK;
}

XslP2pStatus xsl_p2p_frame_decode(XslNetwork network, const uint8_t *data, size_t len,
                                XslP2pFrame *out)
{
    if (!out) return XSL_P2P_BAD_ARGUMENT;
    size_t consumed;
    XslP2pFrame view;
    const XslP2pStatus status = xsl_p2p_frame_prefix(network, data, len, &view, &consumed);
    if (status != XSL_P2P_OK) return status;
    if (consumed != len) return XSL_P2P_TRAILING;
    *out = view;
    return XSL_P2P_OK;
}

/* RFC 3629 scalar values only: no overlong, surrogate, or >U+10FFFF values. */
static int is_utf8(const uint8_t *p, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint8_t lead = p[i++];
        if (lead <= 0x7f) continue;
        size_t cont;
        uint8_t low = 0x80, high = 0xbf;
        if (lead >= 0xc2 && lead <= 0xdf) {
            cont = 1;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            cont = 2;
            if (lead == 0xe0) low = 0xa0;
            if (lead == 0xed) high = 0x9f;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            cont = 3;
            if (lead == 0xf0) low = 0x90;
            if (lead == 0xf4) high = 0x8f;
        } else {
            return 0;
        }
        if (cont > len - i || p[i] < low || p[i] > high) return 0;
        ++i;
        for (size_t j = 1; j < cont; ++j, ++i) {
            if (p[i] < 0x80 || p[i] > 0xbf) return 0;
        }
    }
    return 1;
}

XslP2pStatus xsl_p2p_hello_encode(const XslP2pHello *hello, uint8_t *out,
                                size_t out_cap, size_t *written)
{
    if (!hello || !written || (!hello->address && hello->address_len))
        return XSL_P2P_BAD_ARGUMENT;
    if (hello->address_len > XSL_P2P_MAX_ADVERTISED_ADDR ||
        !is_utf8(hello->address, hello->address_len)) return XSL_P2P_BAD_HELLO;
    const size_t size = XSL_P2P_HELLO_FIXED_SIZE + hello->address_len;
    if (out_cap < size) return XSL_P2P_NO_SPACE;
    if (!out) return XSL_P2P_BAD_ARGUMENT;
    uint8_t prefix[XSL_P2P_HELLO_FIXED_SIZE];
    write_le(prefix, 8, hello->height);
    memcpy(prefix + 8, hello->tip, XSL_HASH_SIZE);
    write_le(prefix + 40, 2, hello->address_len);
    if (hello->address_len) memmove(out + sizeof prefix, hello->address, hello->address_len);
    memcpy(out, prefix, sizeof prefix);
    *written = size;
    return XSL_P2P_OK;
}

XslP2pStatus xsl_p2p_hello_decode(const uint8_t *data, size_t len, XslP2pHello *out)
{
    if (!out || (!data && len)) return XSL_P2P_BAD_ARGUMENT;
    if (len < XSL_P2P_HELLO_FIXED_SIZE) return XSL_P2P_BAD_HELLO;
    const size_t addr_len = (size_t)read_le(data + 40, 2);
    if (addr_len > XSL_P2P_MAX_ADVERTISED_ADDR ||
        addr_len != len - XSL_P2P_HELLO_FIXED_SIZE ||
        !is_utf8(data + XSL_P2P_HELLO_FIXED_SIZE, addr_len)) return XSL_P2P_BAD_HELLO;
    XslP2pHello hello;
    hello.height = read_le(data, 8);
    memcpy(hello.tip, data + 8, XSL_HASH_SIZE);
    hello.address = addr_len ? data + XSL_P2P_HELLO_FIXED_SIZE : NULL;
    hello.address_len = addr_len;
    *out = hello;
    return XSL_P2P_OK;
}
