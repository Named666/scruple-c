#ifndef XSL_WALLET_SEND_DEVNET_H
#define XSL_WALLET_SEND_DEVNET_H
#include "rpc_client.h"
#include "wallet_view.h"
#include "wallet_quote.h"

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
    XSL_DEVNET_SEND_CHANGE, XSL_DEVNET_SEND_FEE_LIMIT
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
#endif
