#ifndef XSL_WALLET_QUOTE_H
#define XSL_WALLET_QUOTE_H

#include "block.h"

typedef enum {
    XSL_WALLET_QUOTE_OK, XSL_WALLET_QUOTE_INVALID, XSL_WALLET_QUOTE_INSUFFICIENT,
    XSL_WALLET_QUOTE_SIZE, XSL_WALLET_QUOTE_OVERFLOW, XSL_WALLET_QUOTE_RESOURCES
} XslWalletQuoteStatus;

typedef struct {
    size_t bytes, inputs, outputs;
    uint64_t fee, send, change, absorbed;
} XslWalletQuote;

/* Quote existing coin control, not automatic selection. The caller supplies
 * an already vetted snapshot of owned, mature, unfrozen and unreserved
 * outputs; this layer neither fetches nor authorizes any spend. Duplicate
 * points use the first row, as in Rust's selected-coin path. No keys, signing,
 * fee-rate rounding, wallet changes, or allocation of a change address.
 * A null amount means Send Max; a zero fee rate uses the relay minimum.
 * On failure out is unchanged. */
XslWalletQuoteStatus xsl_wallet_quote(const XslUtxo *, size_t count,
                                    uint8_t recipient_version, const uint64_t *amount,
                                    uint64_t fee_rate, uint64_t fee_override, XslWalletQuote *out);

/* Select and quote from a vetted wallet snapshot. The caller still verifies
 * ownership, maturity, frozen and pending state. Zero-value or non-v1 rows
 * are ignored; a duplicate follows the same first-row rule as explicit quote.
 * On success selected contains out->inputs indices in Rust selection order,
 * not signing order. Provide space for XSL_MAX_TX_IO indices. Neither output
 * changes on failure. No signing, reserving, allocating change or sending. */
XslWalletQuoteStatus xsl_wallet_select(const XslUtxo *, size_t count,
                                     uint8_t recipient_version, const uint64_t *amount,
                                     uint64_t fee_rate, uint64_t fee_override,
                                     size_t *selected, XslWalletQuote *out);

#endif
