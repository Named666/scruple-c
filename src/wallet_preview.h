#ifndef XSL_WALLET_PREVIEW_H
#define XSL_WALLET_PREVIEW_H
#include "rpc_client.h"
#include "wallet_quote.h"
#include "wallet_view.h"

typedef enum {
    XSL_PREVIEW_OK, XSL_PREVIEW_INVALID, XSL_PREVIEW_WALLET, XSL_PREVIEW_RPC,
    XSL_PREVIEW_CHAIN, XSL_PREVIEW_RESPONSE, XSL_PREVIEW_LIMIT, XSL_PREVIEW_QUOTE
} XslPreviewStatus;

typedef struct {
    XslWalletQuote quote;
    uint64_t height;
    XslHash tip;
    XslUtxo selected[XSL_MAX_TX_IO];
    XslRpcCallResult rpc;
    XslWalletViewResult wallet;
    XslWalletQuoteStatus selection;
} XslWalletPreview;

/* Read only: validate wallet ownership commitments, pin one local RPC
 * credential and require a stable before/after active tip. Exclude all
 * saved frozen and pending outpoints without reconciling or unlocking
 * them. No signing or RPC mutation. An estimate, not a chain reservation. */
XslPreviewStatus xsl_wallet_preview(const char *, XslWalletPassphrase, void *,
                                   const XslRpcClient *, XslNetwork, const char *recipient,
                                   const uint64_t *amount, uint64_t rate, uint64_t floor,
                                   XslWalletPreview *);

/* Same estimator, requiring a private, owned, regular wallet file. */
XslPreviewStatus xsl_wallet_preview_private(const char *, XslWalletPassphrase, void *,
                                           const XslRpcClient *, XslNetwork, const char *,
                                           const uint64_t *, uint64_t, uint64_t, XslWalletPreview *);
#endif
