#ifndef XSL_WALLET_WRITE_INTERNAL_H
#define XSL_WALLET_WRITE_INTERNAL_H
#include "wallet_document.h"

enum { XSL_WALLET_RECORD_MAX = 1024 };
size_t xsl_wallet_make_record(const uint8_t *, uint32_t, char *, size_t,
                              char address[static XSL_ADDRESS_TEXT_MAX]);
int xsl_wallet_make_envelope(XslJsonView payload, const char *, XslWalletBytes *);
#endif
