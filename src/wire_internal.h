#ifndef SCRUPLE_WIRE_INTERNAL_H
#define SCRUPLE_WIRE_INTERNAL_H

#include "commitment.h"

enum { XSL_HEADER_TIMESTAMP_OFFSET = 65, XSL_MAX_BLOCK_TX = 10000,
       XSL_COINBASE_PAYOUT_PREFIX_MAX = 4 * XSL_VARINT_MAX + 34 };

/* Decode only the transaction count immediately after the header. */
XslWireStatus xsl_block_count_prefix(const uint8_t *, size_t, size_t *);
/* From bytes directly after a validated non-genesis header. This reads only
 * the first coinbase output, not the rest of the coinbase or block. */
XslWireStatus xsl_coinbase_payout_prefix(const uint8_t *, size_t, uint64_t height, XslOutput *);

/* Visitor receives a transaction only after its syntax has been checked.
 * It can receive valid prefixes of an invalid block. Keep effects local. */
typedef void (*XslTxVisitor)(void *, const uint8_t *, size_t, size_t);
XslWireStatus xsl_scan_block(const uint8_t *, size_t, XslBlockWire *, XslTxVisitor, void *);

/* Private materialized transaction view. All non-NULL arrays provide
 * XSL_MAX_TX_IO slots. Auth pointers borrow the validated wire buffer. */
typedef struct {
    const uint8_t *keys, *signatures;
    uint8_t version, threshold, key_count;
} XslWireAuth;
typedef struct {
    XslOutPoint *inputs;
    XslOutput *outputs;
    XslWireAuth *authors;
} XslTxFields;

XslWireStatus xsl_read_auth_fields(const uint8_t *, size_t, XslWireAuth *);
XslWireStatus xsl_read_tx_fields(const uint8_t *, size_t, XslTxFields *, XslTxWire *);
XslWireStatus xsl_block_summary_checked(const uint8_t *, size_t, XslBlockWire *, uint8_t root[32],
                                        int *ambiguous);
XslWireStatus xsl_block_summary(const uint8_t *, size_t, XslBlockWire *, uint8_t root[32]);
void xsl_wire_spend_sighash(const uint8_t *, size_t body_len,
                            const XslSpentOutput *, size_t, XslHash out);
void xsl_wire_txid(const uint8_t *, size_t body_len, XslHash out);
void xsl_wire_auth_hash(const XslWireAuth *, uint8_t out[32]);

#endif
