#ifndef XSL_WALLET_SEND_DEVNET_H
#define XSL_WALLET_SEND_DEVNET_H
#include "rpc_client.h"
#include "wallet_view.h"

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
    XSL_DEVNET_SEND_RESERVED, XSL_DEVNET_SEND_SYNC, XSL_DEVNET_SEND_RETAINED
} XslDevnetSendStatus;

typedef struct { char txid[65]; XslRpcCallResult rpc; } XslDevnetSendReceipt;
XslDevnetSendStatus xsl_wallet_send_devnet(const char *, XslWalletPassphrase, void *,
                                          const XslRpcClient *, const XslDevnetSpend *,
                                          XslDevnetSendReceipt *);
#endif
