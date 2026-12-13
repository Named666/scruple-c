#ifndef SCRUPLE_GUI_WALLET_RECEIVE_H
#define SCRUPLE_GUI_WALLET_RECEIVE_H
#include "wallet_append.h"
#include "rpc_client.h"

typedef enum {
    SCRUPLE_RECEIVE_OK, SCRUPLE_RECEIVE_FALLBACK, SCRUPLE_RECEIVE_EMPTY,
    SCRUPLE_RECEIVE_UNAVAILABLE, SCRUPLE_RECEIVE_STALE, SCRUPLE_RECEIVE_WALLET
} ScrupleReceiveStatus;
typedef struct {
    XslWalletReceive key;
    int indexed;
} ScrupleNextReceive;

/* Read-only lookup against one pinned node and one active tip. A fallback is
 * explicitly not a fresh receive candidate. No allocation or wallet edits. */
ScrupleReceiveStatus scruple_wallet_next_receive(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, XslNetwork, ScrupleNextReceive *);
#endif
