#ifndef XSL_WALLET_RBF_QUOTE_H
#define XSL_WALLET_RBF_QUOTE_H

#include "wallet_quote.h"

/* Rust v0.0.7 wallet fee floors for one original transaction. No signing,
 * mutation, claims about ownership, or mempool admission. */
XslWalletQuoteStatus xsl_wallet_rbf_fee(uint64_t original_fee, size_t original_bytes,
    size_t replacement_bytes, uint64_t rate, uint64_t *required);

/* Strategy 1 only. Inputs describe the exact original signed v1 plan, and the
 * caller must independently prove that change_index is eligible owned change,
 * not a payment. On success the only proposed change is a new amount at that
 * index (0 means remove it). All other outputs must remain byte-identical.
 * Insufficient requests a separately evaluated extra-input fallback. */
XslWalletQuoteStatus xsl_wallet_rbf_shrink_quote(const XslOutPoint *, size_t inputs,
    size_t signers, const XslOutput *, size_t outputs, size_t change_index,
    uint64_t original_input_value, size_t original_bytes, uint64_t rate, XslWalletQuote *);

/* Strategy 2 pricing of one already vetted input prefix. It must contain
 * all old inputs and at least one additional confirmed, eligible coin.
 * Does not select or approve inputs. All supplied old outputs are preserved;
 * quote.change, if nonzero, is for a separate new wallet-owned output.
 * SIZE can also signal the refusal to burn a dust-sized excess when no new
 * output fits; callers must not bypass it. Output is unchanged on failure. */
XslWalletQuoteStatus xsl_wallet_rbf_extra_quote(const XslOutPoint *, size_t inputs,
    size_t signers, const XslOutput *, size_t outputs, uint64_t combined_input_value,
    uint64_t original_fee, size_t original_bytes, uint64_t rate, XslWalletQuote *);

/* Strategy 2 selection: the caller must authenticate both snapshots and
 * exclude immature, foreign, frozen and pending extras. Original points
 * are excluded automatically; repeated eligible extra points are rejected.
 * On success, selected contains (quote.inputs - inputs) indexes into extras
 * in selection order.
 * Leave both outputs untouched on failure. No signing or reservation. */
XslWalletQuoteStatus xsl_wallet_rbf_select_extra(const XslUtxo *original, size_t inputs,
    const XslOutput *, size_t outputs, size_t original_bytes, uint64_t rate,
    const XslUtxo *extras, size_t extra_count, size_t selected[XSL_MAX_TX_IO], XslWalletQuote *);

#endif
