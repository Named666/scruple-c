#ifndef XSL_WALLET_PAYOUT_H
#define XSL_WALLET_PAYOUT_H
#include "address.h"
#include "wallet_view.h"

/* Select the first non-change key in file order, falling back to the first
 * key if all are change keys. The returned address is canonical Bech32m
 * on network. This reads one private snapshot and does not reserve a key
 * or mutate wallet data. Output is unchanged on failure. */
XslWalletViewResult xsl_wallet_mining_payout(const char *path, XslNetwork network,
                                            XslWalletPassphrase, void *,
                                            char out[static XSL_ADDRESS_TEXT_MAX]);
#endif
