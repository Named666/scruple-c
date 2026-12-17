#ifndef XSL_WALLET_COIN_EDIT_H
#define XSL_WALLET_COIN_EDIT_H
#include "wallet_document.h"
#include "wallet_balance.h"
#include "wallet_lock.h"

typedef enum {
    XSL_COIN_EDIT_CHANGED, XSL_COIN_EDIT_UNCHANGED, XSL_COIN_EDIT_STALE,
    XSL_COIN_EDIT_INVALID, XSL_COIN_EDIT_RESOURCES
} XslCoinEdit;

/* Internal JSON transform only. Caller must validate live ownership and hold
 * the exact wallet lease before any publication. Output is untouched except
 * on CHANGED, where it is owned by the caller and must be wiped. */
XslCoinEdit xsl_wallet_edit_frozen(XslJsonView, const XslOutPoint *,
                                 int observed_frozen, int desired_frozen,
                                 XslWalletBytes *);
typedef enum {
    XSL_COIN_FREEZE_OK, XSL_COIN_FREEZE_UNCHANGED, XSL_COIN_FREEZE_INVALID,
    XSL_COIN_FREEZE_LOAD, XSL_COIN_FREEZE_LOCK, XSL_COIN_FREEZE_RPC,
    XSL_COIN_FREEZE_STALE, XSL_COIN_FREEZE_IO, XSL_COIN_FREEZE_UNCERTAIN
} XslCoinFreeze;

/* Edits local metadata only. Recheck that the reviewed coin remains owned and
 * unspent at the same authenticated loopback tip. The caller retains the
 * active wallet lease, serializes work under it, and handles UNCERTAIN
 * by reloading the wallet instead of retrying the operation. */
XslCoinFreeze xsl_wallet_freeze_leased(const char *, XslWalletPassphrase, void *,
    const XslRpcClient *, const XslWalletLock *, const char *tip, uint64_t height,
    const XslWalletCoinRow *, int desired_frozen);
#endif
