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

#endif
