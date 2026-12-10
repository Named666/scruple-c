#include "wallet_key.h"

#include "bip39.h"
#include "blake3.h"
#include "wallet_hd.h"

#include <string.h>

static void wipe(void *memory, size_t length)
{
    volatile uint8_t *p = memory;
    while (length--) *p++ = 0;
}

int xsl_wallet_keypair_from_master_seed(
    const uint8_t master_seed[static 64], uint32_t index,
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES])
{
    uint8_t child_seed[32];
    xsl_wallet_child_seed(master_seed, index, child_seed);
    int ok = xsl_sqi_keypair_from_seed(child_seed, public_key, secret_key);
    wipe(child_seed, sizeof child_seed);
    return ok;
}

int xsl_wallet_address_hash(const uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                            uint8_t address_hash[static 32])
{
    if (!public_key || !address_hash) return 0;
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, "scruple-addr-v1", 15);
    blake3_hasher_update(&hasher, public_key, XSL_SQISIGN_KEY_BYTES);
    blake3_hasher_finalize(&hasher, address_hash, 32);
    return 1;
}

int xsl_wallet_keypair_from_mnemonic(
    const char *phrase, const char *passphrase, uint32_t index,
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES],
    uint8_t address_hash[static 32])
{
    if (!phrase || !public_key || !secret_key || !address_hash) return 0;
    uint8_t master_seed[64];
    int ok = xsl_bip39_mnemonic_to_seed(phrase, passphrase, master_seed) &&
             xsl_wallet_keypair_from_master_seed(master_seed, index,
                                                 public_key, secret_key) &&
             xsl_wallet_address_hash(public_key, address_hash);
    wipe(master_seed, sizeof master_seed);
    if (!ok) {
        memset(public_key, 0, XSL_SQISIGN_KEY_BYTES);
        xsl_sqi_secret_key_wipe(secret_key);
        memset(address_hash, 0, 32);
    }
    return ok;
}
