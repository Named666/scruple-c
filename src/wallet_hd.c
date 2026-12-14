#include "wallet_hd.h"
#include "blake3.h"

#include <string.h>

static void le32(uint8_t out[4], uint32_t value)
{
    for (size_t i = 0; i < 4; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static void derive(const uint8_t master_seed[static 64], const char *domain,
                   uint32_t account, uint32_t index, int multisig,
                   uint8_t child_seed[static 32])
{
    uint8_t account_le[4], index_le[4];
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, domain, strlen(domain));
    blake3_hasher_update(&hasher, master_seed, 64);
    if (multisig) {
        le32(account_le, account);
        blake3_hasher_update(&hasher, account_le, sizeof account_le);
    }
    le32(index_le, index);
    blake3_hasher_update(&hasher, index_le, sizeof index_le);
    blake3_hasher_finalize(&hasher, child_seed, 32);
    volatile uint8_t *bytes = (volatile uint8_t *)&hasher;
    for (size_t i = 0; i < sizeof hasher; ++i) bytes[i] = 0;
}

void xsl_wallet_child_seed(const uint8_t master_seed[static 64], uint32_t index,
                           uint8_t child_seed[static 32])
{
    derive(master_seed, "scruple-hd-v1", 0, index, 0, child_seed);
}

void xsl_wallet_multisig_child_seed(const uint8_t master_seed[static 64],
                                    uint32_t account, uint32_t index,
                                    uint8_t child_seed[static 32])
{
    if (account == 0 && index == 0)
        xsl_wallet_child_seed(master_seed, 0, child_seed);
    else
        derive(master_seed, "scruple-ms-hd-v1", account, index, 1, child_seed);
}
