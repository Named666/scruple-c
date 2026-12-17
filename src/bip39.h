#ifndef XSL_BIP39_H
#define XSL_BIP39_H

#include <stddef.h>
#include <stdint.h>

#define XSL_BIP39_ENTROPY_BYTES 32u
#define XSL_BIP39_WORD_COUNT 24u
#define XSL_BIP39_PHRASE_MAX 256u

/* English 24-word BIP-39 encoding for 256-bit entropy. Return 1 on success. */
int xsl_bip39_entropy_to_mnemonic_n(const uint8_t *entropy, size_t entropy_length,
                                    char *phrase, size_t phrase_capacity);
int xsl_bip39_entropy_to_mnemonic(const uint8_t *entropy, char *phrase, size_t phrase_capacity);
/* Parse exactly 24 English words and verify the BIP-39 checksum. */
int xsl_bip39_mnemonic_to_entropy_n(const char *phrase, uint8_t entropy[static 32],
                                    size_t *entropy_length);
int xsl_bip39_mnemonic_to_entropy(const char *phrase, uint8_t *entropy);
/* BIP-39 NFKD + PBKDF2-HMAC-SHA512 (2048 rounds) seed derivation. */
int xsl_bip39_mnemonic_to_seed(const char *phrase, const char *passphrase,
                               uint8_t seed[static 64]);

#endif
