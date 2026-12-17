#ifndef SCRUPLE_GUI_WALLET_HISTORY_H
#define SCRUPLE_GUI_WALLET_HISTORY_H
#include "wallet_view.h"
#include "rpc_client.h"
#include "address.h"

enum { SCRUPLE_HISTORY_ROWS = 20, SCRUPLE_HISTORY_MAX_OFFSET = 10000 };
typedef enum {
    SCRUPLE_HISTORY_OK, SCRUPLE_HISTORY_WALLET, SCRUPLE_HISTORY_LIMIT,
    SCRUPLE_HISTORY_RPC, SCRUPLE_HISTORY_STALE, SCRUPLE_HISTORY_RESPONSE
} ScrupleHistoryStatus;
typedef enum {
    SCRUPLE_HISTORY_MINED, SCRUPLE_HISTORY_RECEIVED, SCRUPLE_HISTORY_SENT, SCRUPLE_HISTORY_SELF
} ScrupleHistoryDirection;
typedef struct {
    char txid[65];
    uint64_t magnitude, fee, height, timestamp, confirmations;
    int negative, pending;
    ScrupleHistoryDirection direction;
} ScrupleHistoryRow;
typedef struct {
    uint64_t offset;
    int confirmed_only, anchored;
    XslNetwork network;
    XslHash tip, keys;
} ScrupleHistoryCursor;
typedef struct {
    ScrupleHistoryRow rows[SCRUPLE_HISTORY_ROWS];
    size_t count;
    uint64_t height;
    int more;
    ScrupleHistoryCursor cursor;
} ScrupleWalletHistory;

/* Recent node-observed history for wallet key addresses. No wallet write,
 * rebroadcast, reconciliation, private data in replies or WebView IPC. */
ScrupleHistoryStatus scruple_wallet_history(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, XslNetwork, ScrupleWalletHistory *);
/* Confirmed browsing excludes mempool rows because that would make RPC
 * offsets unstable. The next request must carry the returned anchor. */
ScrupleHistoryStatus scruple_wallet_history_page(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, XslNetwork, ScrupleHistoryCursor, ScrupleWalletHistory *);
#endif
