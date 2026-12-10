#ifndef SCRUPLE_WALLET_KEY_H
#define SCRUPLE_WALLET_KEY_H

#include "wallet_sqi.h"

int xsl_wallet_keypair_from_master_seed(
    const uint8_t master_seed[static 64], uint32_t index,
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES]);
int xsl_wallet_keypair_from_mnemonic(
    const char *phrase, const char *passphrase, uint32_t index,
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES],
    uint8_t address_hash[static 32]);
int xsl_wallet_address_hash(const uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                            uint8_t address_hash[static 32]);

#endif
