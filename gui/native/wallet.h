#ifndef SCRUPLE_GUI_WALLET_H
#define SCRUPLE_GUI_WALLET_H
#include "wallet_append.h"
#include "wallet_rescan.h"
#include "wallet_balance.h"

/* Private native UI entry points; none are registered with CrossWeb IPC. */
XslWalletCreateResult scruple_gui_wallet_create(const char *, const char *,
    char [static XSL_BIP39_PHRASE_MAX], XslWalletReceive *);
XslWalletViewResult scruple_gui_wallet_open(const char *, const char *,
    XslWalletReceive *, int *);
XslWalletAppendResult scruple_gui_wallet_receive(const char *, const char *,
    XslWalletReceive *);
/* A restored wallet remains saved even if the separately reported scan fails. */
XslWalletCreateResult scruple_gui_wallet_recover(const char *, const char *, const char *);
XslRescanResult scruple_gui_wallet_rescan(const char *, const char *, const XslRpcClient *,
    XslRescanSummary *);
XslWalletBalanceResult scruple_gui_wallet_balance(const char *, const char *, const XslRpcClient *,
    XslWalletBalance *);
#endif
