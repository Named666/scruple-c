#ifndef XSL_WALLET_CREATE_H
#define XSL_WALLET_CREATE_H

#include "address.h"
#include "bip39.h"
#include "wallet_lock.h"

enum { XSL_WALLET_DEFAULT_GAP = 20, XSL_WALLET_MAX_INITIAL_KEYS = 1024 };

typedef enum {
    XSL_WALLET_CREATE_OK, XSL_WALLET_CREATE_EXISTS, XSL_WALLET_CREATE_BUSY,
    XSL_WALLET_CREATE_INPUT, XSL_WALLET_CREATE_IO, XSL_WALLET_CREATE_CRYPTO
} XslWalletCreateResult;

/* Save only a fresh wallet. Entropy is caller-owned; phrase and the optional
 * public first address are filled only on success. Wipe the phrase promptly.
 * A NULL password chooses a plaintext v1 envelope. */
XslWalletCreateResult xsl_wallet_create(const char *path,
     const uint8_t *entropy, size_t entropy_len, uint32_t initial_keys, const char *password,
     char phrase[static XSL_BIP39_PHRASE_MAX], char first_address[static XSL_ADDRESS_TEXT_MAX]);

/* Same create-only semantics; the caller retains the exclusive lease. */
XslWalletCreateResult xsl_wallet_create_leased(const char *, const uint8_t *,
    size_t, uint32_t, const char *, char [static XSL_BIP39_PHRASE_MAX],
    char [static XSL_ADDRESS_TEXT_MAX], const XslWalletLock *);

#endif
