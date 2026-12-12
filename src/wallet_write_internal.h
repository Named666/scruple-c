#ifndef XSL_WALLET_WRITE_INTERNAL_H
#define XSL_WALLET_WRITE_INTERNAL_H
#include "wallet_document.h"

enum { XSL_WALLET_RECORD_MAX = 1024 };
size_t xsl_wallet_make_record(const uint8_t *, uint32_t, char *, size_t,
                              char address[static XSL_ADDRESS_TEXT_MAX]);
int xsl_wallet_make_envelope(XslJsonView payload, const char *, XslWalletBytes *);
typedef struct { XslJsonView target, value; } XslWalletEdit;
XslJsonView xsl_wallet_span(const void *, size_t);
int xsl_wallet_edit(XslJsonView source, XslWalletEdit *, size_t, XslWalletBytes *);
int xsl_wallet_edit_envelope(const XslWalletDocument *, XslWalletBytes, XslWalletBytes *);
/* Return 1 for used, 0 for unused, -1 for a failed lookup. Stage all skipped
 * HD keys and the selected change key; the caller owns the sole wallet save. */
typedef int (*XslWalletChangeUsed)(void *, const XslHash);
int xsl_wallet_stage_change(XslJsonView, XslWalletChangeUsed, void *, XslWalletBytes *, XslHash);
#endif
