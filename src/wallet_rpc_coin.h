#ifndef XSL_WALLET_RPC_COIN_H
#define XSL_WALLET_RPC_COIN_H
#include "json_view.h"
#include "wire.h"

typedef struct {
    XslOutPoint point;
    uint64_t amount;
    int mature, coinbase;
    uint8_t hash[32], txid[32], version;
} XslWalletRpcCoin;
int xsl_wallet_rpc_point(XslJsonView, XslOutPoint *);
int xsl_wallet_rpc_point_order(const XslOutPoint *, const XslOutPoint *);
int xsl_wallet_rpc_coin(XslJsonView, XslWalletRpcCoin *);
#endif
