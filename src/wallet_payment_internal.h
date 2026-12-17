#ifndef XSL_WALLET_PAYMENT_INTERNAL_H
#define XSL_WALLET_PAYMENT_INTERNAL_H
#include "wallet_document.h"
#include "wallet_preview.h"

typedef struct { XslHash id; uint64_t height; } XslWalletTip;
XslPreviewStatus xsl_wallet_read_tip(const XslRpcPin *, XslNetwork, XslWalletTip *, XslRpcCallResult *);

/* Caller owns the document and pin for the entire operation. Same selector
 * and bounded read path for preview and signed payments. */
XslPreviewStatus xsl_wallet_select_live(XslJsonView, const XslRpcPin *, XslNetwork, uint8_t,
                                        const uint64_t *, uint64_t, uint64_t, XslWalletPreview *);
XslPreviewStatus xsl_wallet_select_reviewed_live(XslJsonView, const XslRpcPin *, XslNetwork, uint8_t,
    const uint64_t *, uint64_t, uint64_t, const XslReviewedCoins *, XslWalletPreview *);
#endif
