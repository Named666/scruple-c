#ifndef SCRUPLE_GUI_WALLET_H
#define SCRUPLE_GUI_WALLET_H
#include "wallet_append.h"

/* Private native UI entry points; none are registered with CrossWeb IPC. */
XslWalletCreateResult scruple_gui_wallet_create(const char *, const char *,
    char [static XSL_BIP39_PHRASE_MAX], XslWalletReceive *);
XslWalletViewResult scruple_gui_wallet_open(const char *, const char *,
    XslWalletReceive *, int *);
XslWalletAppendResult scruple_gui_wallet_receive(const char *, const char *,
    XslWalletReceive *);
#endif
