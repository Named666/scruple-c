#include "multisig_public_pool.h"
#include "blake3.h"

#include <string.h>

static int valid_shape(const XslMultisigPublicVault *vault)
{
    if (!vault || !vault->cosigners || !vault->threshold ||
        vault->threshold > vault->count || vault->count > XSL_MAX_MULTISIG_KEYS) return 0;
    uint32_t length = vault->cosigners[0].active_count;
    if (!length || length > XSL_VAULT_MAX_POOL) return 0;
    for (size_t i = 0; i < vault->count; ++i) {
        const XslMultisigPublicPool *pool = &vault->cosigners[i];
        if (!pool->active || pool->active_count != length ||
            pool->reserve_count > XSL_VAULT_MAX_POOL - length ||
            (pool->reserve_count && !pool->reserve) ||
            (i && memcmp(vault->cosigners[i - 1].active, pool->active, XSL_SQISIGN_KEY_BYTES) >= 0))
            return 0;
    }
    return 1;
}

static const uint8_t *at(const XslMultisigPublicPool *p, uint32_t index)
{
    return p->active + (size_t)index * XSL_SQISIGN_KEY_BYTES;
}

int xsl_multisig_pool_descriptor(const XslMultisigPublicVault *vault, uint32_t index,
                                XslMultisigDescriptor *out)
{
    if (!out || !valid_shape(vault) || index >= vault->cosigners[0].active_count) return 0;
    uint8_t keys[XSL_MAX_MULTISIG_KEYS * XSL_SQISIGN_KEY_BYTES];
    for (size_t i = 0; i < vault->count; ++i)
        memcpy(keys + i * XSL_SQISIGN_KEY_BYTES, at(&vault->cosigners[i], index), XSL_SQISIGN_KEY_BYTES);
    return xsl_multisig_descriptor(vault->threshold, vault->count, keys, out);
}

static void le32(blake3_hasher *hasher, uint32_t n)
{
    uint8_t bytes[] = {(uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24)};
    blake3_hasher_update(hasher, bytes, sizeof bytes);
}

static int unique_rotations(const XslMultisigPublicVault *vault)
{
    uint32_t active = vault->cosigners[0].active_count;
    for (uint32_t index = 1; index < active; ++index)
        for (size_t i = 0; i < vault->count; ++i)
            for (size_t j = i + 1; j < vault->count; ++j)
                if (!memcmp(at(&vault->cosigners[i], index), at(&vault->cosigners[j], index),
                            XSL_SQISIGN_KEY_BYTES)) return 0;
    return 1;
}

int xsl_multisig_pool_validate(const XslMultisigPublicVault *vault)
{
    return valid_shape(vault) && unique_rotations(vault);
}

int xsl_multisig_pool_checksum(XslNetwork net, const XslMultisigPublicVault *vault,
                              const XslHash expected_id, XslHash checksum)
{
    if (!expected_id || !checksum || !valid_shape(vault)) return 0;
    uint8_t network;
    switch (net) {
    case XSL_MAINNET: network = 0; break;
    case XSL_TESTNET: network = 1; break;
    case XSL_DEVNET: network = 2; break;
    default: return 0;
    }
    uint8_t keys[XSL_MAX_MULTISIG_KEYS * XSL_SQISIGN_KEY_BYTES];
    for (size_t i = 0; i < vault->count; ++i)
        memcpy(keys + i * XSL_SQISIGN_KEY_BYTES, vault->cosigners[i].active, XSL_SQISIGN_KEY_BYTES);
    XslHash id;
    if (!xsl_address_hash_multisig(vault->threshold, vault->count, keys, id) ||
        memcmp(id, expected_id, sizeof id) || !unique_rotations(vault)) return 0;

    uint32_t active = vault->cosigners[0].active_count;
    static const char domain[] = "scruple-vault-backup-v1";
    uint8_t tags[] = {network, vault->threshold};
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, sizeof domain - 1);
    blake3_hasher_update(&h, tags, sizeof tags);
    le32(&h, vault->account);
    le32(&h, (uint32_t)vault->count);
    le32(&h, active);
    for (size_t i = 0; i < vault->count; ++i) {
        const XslMultisigPublicPool *p = &vault->cosigners[i];
        blake3_hasher_update(&h, p->active, (size_t)active * XSL_SQISIGN_KEY_BYTES);
        le32(&h, p->reserve_count);
        if (p->reserve_count)
            blake3_hasher_update(&h, p->reserve, (size_t)p->reserve_count * XSL_SQISIGN_KEY_BYTES);
    }
    blake3_hasher_finalize(&h, checksum, XSL_HASH_SIZE);
    return 1;
}
