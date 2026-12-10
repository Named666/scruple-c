#ifndef SCRUPLE_P2P_WIRE_H
#define SCRUPLE_P2P_WIRE_H

#include "commitment.h"

enum {
    XSL_P2P_FRAME_HEADER_SIZE = 9,
    XSL_P2P_MAX_FRAME_PAYLOAD = 1000128, /* upstream MAX_BLOCK_SIZE + 128 */
    XSL_P2P_HELLO_FIXED_SIZE = 42,
    XSL_P2P_MAX_ADVERTISED_ADDR = 128
};

enum {
    XSL_P2P_MSG_HELLO = 1,
    XSL_P2P_MSG_GET_HEADERS = 2,
    XSL_P2P_MSG_HEADERS = 3,
    XSL_P2P_MSG_GET_BLOCK = 4,
    XSL_P2P_MSG_BLOCK = 5,
    XSL_P2P_MSG_TX_STEM = 6,
    XSL_P2P_MSG_TX_FLUFF = 7,
    XSL_P2P_MSG_PING = 8,
    XSL_P2P_MSG_PONG = 9,
    XSL_P2P_MSG_GET_PEERS = 10,
    XSL_P2P_MSG_PEERS = 11,
    XSL_P2P_MSG_TX_BUMP = 12,
    XSL_P2P_MSG_DSPROOF = 13
};

typedef enum {
    XSL_P2P_OK,
    XSL_P2P_NEED_MORE,
    XSL_P2P_BAD_NETWORK,
    XSL_P2P_BAD_MAGIC,
    XSL_P2P_OVERSIZED,
    XSL_P2P_NO_SPACE,
    XSL_P2P_TRAILING,
    XSL_P2P_BAD_HELLO,
    XSL_P2P_BAD_ARGUMENT
} XslP2pStatus;

typedef struct {
    uint8_t kind;
    size_t payload_len;
} XslP2pFrameHeader;

typedef struct {
    XslP2pFrameHeader header;
    /* Borrowed from the input buffer. NULL for an empty payload. */
    const uint8_t *payload;
} XslP2pFrame;

typedef struct {
    uint64_t height;
    XslHash tip;
    /* Borrowed, UTF-8, length-delimited (not NUL terminated). NULL if empty. */
    const uint8_t *address;
    size_t address_len;
} XslP2pHello;

/* No frame checksum exists upstream. Message-specific kind and payload
 * validation belong to the dispatch layer, not the framing codec.
 * On failure all non-NULL output arguments are unchanged. */
XslP2pStatus xsl_p2p_frame_header_encode(XslNetwork network, uint8_t kind,
                                       size_t payload_len, uint8_t *out,
                                       size_t out_cap);
XslP2pStatus xsl_p2p_frame_header_decode(XslNetwork network, const uint8_t *data,
                                       size_t len, XslP2pFrameHeader *out);
XslP2pStatus xsl_p2p_frame_encode(XslNetwork network, uint8_t kind,
                                const uint8_t *payload, size_t payload_len,
                                uint8_t *out, size_t out_cap, size_t *written);

/* Prefix decode is for TCP accumulation: one frame consumed only on OK.
 * NEED_MORE is normal on short input; EOF after partial input is a transport
 * error. On BAD_MAGIC/OVERSIZED, close the stream rather than resynchronize.
 * Exact decode additionally rejects bytes beyond a complete first frame. */
XslP2pStatus xsl_p2p_frame_prefix(XslNetwork network, const uint8_t *data, size_t len,
                                XslP2pFrame *out, size_t *consumed);
XslP2pStatus xsl_p2p_frame_decode(XslNetwork network, const uint8_t *data, size_t len,
                                XslP2pFrame *out);

/* HELLO: height u64 LE, 32-byte tip hash, address length u16 LE, UTF-8 bytes.
 * Configuration is expected to use a canonical, at-most-128-byte address:
 * encoding rejects longer values rather than slicing UTF-8 at byte 128.
 * The empty address means the peer did not advertise a listen address.
 * Syntax validation does not approve an address for dialing or sharing. */
XslP2pStatus xsl_p2p_hello_encode(const XslP2pHello *hello, uint8_t *out,
                                size_t out_cap, size_t *written);
XslP2pStatus xsl_p2p_hello_decode(const uint8_t *data, size_t len, XslP2pHello *out);

#endif
