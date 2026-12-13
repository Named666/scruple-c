#ifndef XSL_WALLET_SEND_DEVNET_H
#define XSL_WALLET_SEND_DEVNET_H
#include "address.h"
#include "rpc_client.h"
#include "wallet_view.h"
#include "wallet_lock.h"
#include "wallet_preview.h"

typedef struct {
    XslOutPoint point;
    XslHash creating_txid;
    const char *from, *to;  /* Explicit devnet Bech32m addresses. */
    uint64_t amount, fee;
} XslDevnetSpend;

typedef enum {
    XSL_DEVNET_SEND_OK, XSL_DEVNET_SEND_INVALID, XSL_DEVNET_SEND_AUTH, XSL_DEVNET_SEND_BUSY,
    XSL_DEVNET_SEND_WALLET, XSL_DEVNET_SEND_OWNER, XSL_DEVNET_SEND_RPC, XSL_DEVNET_SEND_CHAIN,
    XSL_DEVNET_SEND_COIN, XSL_DEVNET_SEND_SIGN, XSL_DEVNET_SEND_FROZEN,
    XSL_DEVNET_SEND_RESERVED, XSL_DEVNET_SEND_SYNC, XSL_DEVNET_SEND_RETAINED,
    XSL_DEVNET_SEND_CHANGE, XSL_DEVNET_SEND_FEE_LIMIT, XSL_DEVNET_SEND_REVIEW_CHANGED
} XslDevnetSendStatus;

typedef struct { char txid[65]; XslRpcCallResult rpc; } XslDevnetSendReceipt;
XslDevnetSendStatus xsl_wallet_send_devnet(const char *, XslWalletPassphrase, void *,
                                          const XslRpcClient *, const XslDevnetSpend *,
                                          XslDevnetSendReceipt *);

/* Fee-aware, single-recipient payment. Only authenticated loopback devnet;
 * no wallet mutation unless the exact signed transaction can be reserved. */
typedef struct {
    const char *to;
    uint64_t amount, rate, fee_limit;
} XslDevnetPayment;

XslDevnetSendStatus xsl_wallet_pay_devnet(const char *, XslWalletPassphrase, void *,
                                         const XslRpcClient *, const XslDevnetPayment *,
                                         XslDevnetSendReceipt *, XslWalletQuote *);
/* An opaque, short-lived review for an exact devnet payment. The wallet
 * document, pinned RPC identity, tip, outputs and selected inputs are bound.
 * A review never holds a password, decrypts only for the current call, and
 * cannot be confirmed more than once. Free it after cancel or any outcome. */
typedef struct XslDevnetReview XslDevnetReview;
typedef struct {
    char recipient[XSL_ADDRESS_TEXT_MAX];
    XslWalletQuote quote;
    uint64_t height;
} XslDevnetReviewInfo;
XslDevnetSendStatus xsl_wallet_review_devnet(const char *path, XslWalletPassphrase, void *,
    const XslRpcClient *, const XslDevnetPayment *, XslDevnetReview **, XslDevnetReviewInfo *);
/* Same fixed-amount private-devnet contract, but every reviewed coin is
 * bound to the supplied wallet snapshot. Confirmation cannot substitute
 * automatic inputs and cannot switch out of private devnet. */
XslDevnetSendStatus xsl_wallet_review_selected_devnet(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, const XslDevnetPayment *, const XslReviewedCoins *,
    XslDevnetReview **, XslDevnetReviewInfo *);
/* Prepare a one-output, zero-change Send Max review. NULL coins means
 * automatic sweep selection; a supplied selection may never be broadened.
 * There is intentionally no unreviewed sweep or public-network endpoint. */
XslDevnetSendStatus xsl_wallet_review_sweep_devnet(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, const char *recipient, uint64_t rate, uint64_t fee_limit,
    const XslReviewedCoins *, XslDevnetReview **, XslDevnetReviewInfo *);
XslDevnetSendStatus xsl_wallet_confirm_devnet(XslDevnetReview *, XslWalletPassphrase, void *,
    XslDevnetSendReceipt *);
/* Confirmation borrows the exclusive lease for the reviewed wallet. Caller
 * holds it and serializes use through the entire confirmation. */
XslDevnetSendStatus xsl_wallet_confirm_devnet_leased(XslDevnetReview *, XslWalletPassphrase,
    void *, XslDevnetSendReceipt *, const XslWalletLock *);
void xsl_wallet_review_free(XslDevnetReview *);
#endif
