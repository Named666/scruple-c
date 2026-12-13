#ifndef XSL_WALLET_PENDING_INTERNAL_H
#define XSL_WALLET_PENDING_INTERNAL_H
#include "wallet_document.h"

/* Decode and check the ID and wire shape of saved pending bytes. The caller
 * must wipe the buffer even on failure. This is not a validation or broadcast. */
int xsl_wallet_decode_pending(XslJsonView, const char *txid, XslWalletBytes *);
#endif
