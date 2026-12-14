#ifndef SCRUPLE_WIRE_H
#define SCRUPLE_WIRE_H

#include <stddef.h>
#include <stdint.h>

enum { XSL_HEADER_SIZE = 85, XSL_VARINT_MAX = 10 };

typedef enum {
    XSL_WIRE_OK, XSL_WIRE_EOF, XSL_WIRE_NONCANONICAL,
    XSL_WIRE_OVERFLOW, XSL_WIRE_TRAILING, XSL_WIRE_BOUNDS
} XslWireStatus;

typedef struct {
    uint8_t version;
    uint8_t prev_hash[32], merkle_root[32];
    uint64_t timestamp;
    uint32_t target_bits;
    uint64_t nonce;
} XslHeader;

enum { XSL_MAX_MULTISIG_KEYS = 15, XSL_MAX_RBF_SHRINK_PROOFS = 4, XSL_MAX_TX_IO = 1024, XSL_SQISIGN_KEY_BYTES = 83, XSL_SQISIGN_SIG_BYTES = 176 };

typedef struct {
    uint64_t height;
    uint32_t tx_index, out_index;
} XslOutPoint;

typedef struct {
    uint64_t amount;
    uint8_t version, address[32];
} XslOutput;

typedef struct {
    /* Offsets into caller-owned wire bytes; body_len excludes spend authorizations. */
    size_t body_len;
    size_t input_count, output_count, auth_count;
    int is_coinbase;
    uint64_t height; /* Only meaningful for coinbase. */
} XslTxWire;

typedef struct {
    XslHeader header;
    size_t tx_count;
} XslBlockWire;

typedef struct {
    uint8_t old_txid[32];
    const uint8_t *auth; /* Borrowed canonical TxAuth, including its version tag. */
    size_t auth_len;
} XslRbfShrinkProof;

typedef struct {
    XslTxWire tx;
    size_t tx_len, proof_count;
    XslRbfShrinkProof proofs[XSL_MAX_RBF_SHRINK_PROOFS];
} XslTxBumpWire;

/* Wire syntax only, NOT consensus verification. No allocations or I/O.
 * Input must describe len readable bytes (NULL is permitted for length zero).
 * Successful decodes consume the full span. Output is unchanged on failure. */
size_t xsl_varint_encode(uint64_t value, uint8_t out[static XSL_VARINT_MAX]);
XslWireStatus xsl_varint_decode(const uint8_t *data, size_t len, uint64_t *out);
void xsl_header_encode(const XslHeader *header, uint8_t out[static XSL_HEADER_SIZE]);
XslWireStatus xsl_header_decode(const uint8_t *data, size_t len, XslHeader *out);
XslWireStatus xsl_tx_inspect(const uint8_t *data, size_t len, XslTxWire *out);
/* Layout only; callers must enforce envelope byte limits, ownership signatures,
 * conflicts, replacement policy and fee checks before using a bump. */
XslWireStatus xsl_tx_bump_inspect(const uint8_t *data, size_t len, XslTxBumpWire *out);
/* Encode already prepared transaction and authorizations with canonical wire
 * checks only. Input spans must not overlap out. Returns 0 and does not
 * modify out on invalid input or insufficient capacity. No signing or I/O. */
size_t xsl_tx_bump_encode(const uint8_t *tx, size_t tx_len, const XslRbfShrinkProof *,
                          size_t proof_count, uint8_t *out, size_t cap);
typedef struct {
    XslOutPoint point;
    uint8_t original_id[32];
    const uint8_t *conflicting_tx; /* Borrowed from the inspected payload. */
    size_t tx_len;
} XslDsProofWire;
/* Canonical wire only. A parsed proof never authorizes an alert by itself. */
XslWireStatus xsl_dsproof_inspect(const uint8_t *, size_t, XslDsProofWire *);
/* Serialize an already inspected transaction span into a separate buffer. */
size_t xsl_dsproof_encode(const XslDsProofWire *, uint8_t *, size_t);
XslWireStatus xsl_block_inspect(const uint8_t *data, size_t len, XslBlockWire *out);

#endif
