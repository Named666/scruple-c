#ifndef XSL_WALLET_ENTROPY_H
#define XSL_WALLET_ENTROPY_H

#include <stddef.h>
#include <stdint.h>

#define XSL_WALLET_ENTROPY_BYTES 32u

typedef enum {
    XSL_WALLET_ENTROPY_OK = 0,
    XSL_WALLET_ENTROPY_INVALID,
    XSL_WALLET_ENTROPY_TOO_SHORT,
    XSL_WALLET_ENTROPY_RANDOM_FAILURE
} XslWalletEntropyStatus;

/* Inputs are UTF-8 strings. Whitespace normalization follows Rust char::is_whitespace/str::trim. */
XslWalletEntropyStatus xsl_wallet_entropy_dice(const char *rolls, int mix_os_rng,
                                                uint8_t output[static 32]);
XslWalletEntropyStatus xsl_wallet_entropy_coins(const char *flips, int mix_os_rng,
                                                 uint8_t output[static 32]);
XslWalletEntropyStatus xsl_wallet_entropy_hex(const char *hex_text, int mix_os_rng,
                                               uint8_t output[static 32]);
XslWalletEntropyStatus xsl_wallet_entropy_text(const char *text, int mix_os_rng,
                                                uint8_t output[static 32]);
int xsl_wallet_estimate_dice(const char *rolls, size_t *count, double *bits);
int xsl_wallet_estimate_coins(const char *flips, size_t *count, double *bits);

#endif
