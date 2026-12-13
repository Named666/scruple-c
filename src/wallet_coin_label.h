#ifndef XSL_WALLET_COIN_LABEL_H
#define XSL_WALLET_COIN_LABEL_H
#include "wallet_coin_edit.h"

/* Rewrite one canonical outpoint label, with Rust's Unicode trim and
 * empty-means-remove semantics. Strings must be valid UTF-8, up to 127 bytes
 * after trim. A caller may not use a truncated label as its review witness. */
XslCoinEdit xsl_wallet_edit_coin_label(XslJsonView, const XslOutPoint *,
    const char *observed, const char *draft, XslWalletBytes *);
/* Same lease, witness and durability contract as xsl_wallet_freeze_leased.
 * A label is local metadata, even for an immature or frozen live coin. */
XslCoinFreeze xsl_wallet_coin_label_leased(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, const XslWalletLock *, const char *tip, uint64_t height,
    const XslWalletCoinRow *, const char *draft);
#endif
