#ifndef XSL_WALLET_TX_H
#define XSL_WALLET_TX_H
#include "block.h"
#include "wallet_sqi.h"

typedef struct {
    const uint8_t *public_key;  /* 83-byte SQIsign Round 3 Level 1 key */
    const uint8_t *secret_key;  /* 270-byte corresponding secret key */
} XslWalletTxKey;

typedef struct {
    XslNetwork network;
    uint64_t next_height;
    const XslUtxo *coins;       /* Already selected from the same active view. */
    size_t coin_count;
    const XslOutput *outputs;   /* Exact caller-approved amounts, including any change. */
    size_t output_count;
    const XslWalletTxKey *keys; /* Only v1 input owners are supported. */
    size_t key_count;
    uint64_t fee;             /* Exact fee, not a rate or a cap. */
} XslWalletTxPlan;

typedef struct {
    uint8_t *raw;
    size_t size;
    XslTxIds ids;
    XslHash sighash;
} XslWalletSignedTx;

typedef enum {
    XSL_WALLET_TX_OK, XSL_WALLET_TX_INVALID, XSL_WALLET_TX_OWNER,
    XSL_WALLET_TX_FEE, XSL_WALLET_TX_POLICY, XSL_WALLET_TX_CRYPTO,
    XSL_WALLET_TX_RESOURCES
} XslWalletTxStatus;

/* Build one policy-checked transaction, sorting inputs, outputs and distinct
 * signers as in the Rust wallet. Does not choose coins, reserve inputs,
 * derive change, check a live node, save a wallet, or broadcast. No secret
 * bytes are copied or retained; the caller owns their lifetime. The caller
 * passes an empty result, which stays empty on failure. */
XslWalletTxStatus xsl_wallet_sign_tx(const XslWalletTxPlan *, XslWalletSignedTx *);
void xsl_wallet_signed_tx_free(XslWalletSignedTx *);
#endif
